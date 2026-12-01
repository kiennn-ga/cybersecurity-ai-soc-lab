# Candidate sua all-string key serializer

Ngay review 2026-11-18: native-key-diagnostic.csv co 15/15 current key_material dung bucket number, typeof(soc_time_text)=Number; ca 15 candidate_material dung string va khop original expected key. Independent hashes cua 30 material/current-candidate deu khop. Count, first/last va metadata khop. Xem evaluation/week5_reports/key_string_diagnostic_review.json. Ket qua FAIL cu duoc giu, khong doi expected.

## Phan sua repo

- App candidate 0.1.2, adapter 0.1.1-draft, config 0.1.2-draft. Van schema/key contract v1 all strings; khong thay detection selection hoac snapshot checksum tuan 4.
- Tat ca ba path bucket, record_id, raw_sha256 dung `mv_to_json_array(mvappend(...),false())` thay JSON type inference. Missing identity van N/A/missing_identity_or_time; khong tu tao key cho row thieu nguon.
- Bon saved search tiep tuc disabled, unscheduled, webhook off; cron/grace/suppression khong doi.
- Backup 9 file truoc sua va hash map: logs/week5-key-repair/pre-0.1.2/. Day la backup REPO, khong phai snapshot live Splunk.
- Ban cai lab chua duoc thay doi; khong dung helper patch actions cu de cai 0.1.2. Khong reset ledger hoac xoa key cu. Key impl cu co the khac key contract dung cho cung event; rollout can ghi version/cutover/replay mapping de khong nham unique hay duplicate.

## 1. Native adapter lan dau (historical)

```powershell
Get-Content -Raw -Encoding UTF8 .\evaluation\week5_probes\key-string-repair\native-adapter-check.spl | Set-Clipboard
```

Dan vao Splunk Search, SPL thuong, **All time**. Query embed adapter moi tu repo nen chua can cai app. Chay ad hoc, export Statistics CSV/SID va warning neu co.

Mong doi **9 dong K01–K09**, moi dong PASS_ADAPTER_STRING_KEY, 4 cot *_matches deu 1. K07 la missing-identity negative control: event_key=N/A, key_material rong, status PASS vi dung contract tu choi normalize. Tong 8 valid key, 1 missing control; khong phai 9 alert.

| Case | Noi dung |
|---|---|
| K01 | BF numeric epoch, string bucket key |
| K02 | PS record ID leading zeros, fractional epoch, host trim/case |
| K03 | PS 4104, ChannelName/RecordNumber aliases |
| K04 | Credential Sysmon 10 record identity |
| K05 | Persistence Security 4698 record identity |
| K06 | Credential raw fallback, Unicode, quotes/backslash and UTF-8 raw hash |
| K07 | Persistence missing both identity paths remains invalid |
| K08 | BF Unicode user |
| K09 | PS missing record ID falls back to original raw/source |

Query nay adapter-only; khong kiem detector selection cho PS/CD/PER, khong phai event lab that hay E2E. Khong copy marker source nay vao core. Full BF selection duoc kiem rieng o buoc 2.

### Ket qua lan dau va buoc tiep theo: explicit input v2

CSV native-adapter-check.csv SHA256 8c0f4a8a356a075de5e46b34b1a7b2bd93187c0f8b8bbb757f33694bb2022ba0 da review: **7 PASS, 2 FAIL K06/K09**. Hai raw-fallback case tra key_method=missing, key=N/A; output cu chua xuat source/sourcetype/soc_raw_sha256 nen chua ket luan precondition nao mat. Bucket/record-ID keys, BF Unicode va missing-identity control K07 khop. Bao cao: evaluation/week5_reports/key_adapter_first_native_review.json. Raw CSV, original query va controls duoc giu byte-identical tai logs/week5-key-repair/adapter-first-8c0f4a8a356a/.

Fixture cu dua vao auto-spath cho JSON field `_raw`, trong khi makeresults mac dinh khong co raw event. Khong the tu coi raw bytes da vao adapter. Bien the v2 **gan canonical `_raw` bang eval**, va gan source/sourcetype khi fixture co khai bao; adapter, expected material/key va missing-identity rule KHONG doi. Khong them source/sourcetype cho K07.

Chay query moi, khong chay lai query historical o tren:

```powershell
Get-Content -Raw -Encoding UTF8 .\evaluation\week5_probes\key-string-repair\native-adapter-explicit-input-check.spl | Set-Clipboard
```

Splunk Search, SPL thuong, All time, ad hoc; export CSV/SID va warnings. Mong doi 9 dong K01–K09, PASS_ADAPTER_STRING_KEY_EXPLICIT_INPUT, cac cot *_matches=1. K07 van N/A/missing la dung, khong duoc ep thanh key hop le. `soc_raw_sha256` va `expected_raw_sha256` cho biet raw bytes vao adapter co khop hay khong. Hai case BF ghi raw_input_check_scope=not_used_by_bucket_key, raw_input_matches=1 chi la skip check khong ap dung, khong phai bang chung BF raw hash. Bay case non-BF phai co raw hash dung, ke ca K07 raw co nhung thieu identity path.

Ket qua v2 chua chay native. Neu van FAIL, giu source/sourcetype/raw hash va status de tach fixture input, fallback preconditions va serializer; khong sua expected, app hay ledger de ep PASS. Day van la control tong hop, khong cai candidate vao lab hay nghiem thu E2E.

## 2. Retest full BF 35 case/phase voi adapter moi

```powershell
Get-Content -Raw -Encoding UTF8 .\evaluation\week5_probes\key-string-repair\native-bf-phase-retest.spl | Set-Clipboard
```

All time, SPL thuong, ad hoc. Mong doi **35 dong PASS_FULL_BF_PHASE_EXPECTATION**, mismatch_groups=0, tong actual/expected rows 15, 5 distinct keys. F02 count 5->6->6 phai cung key dung all-string contract; F03 hai key khac nhau. Export CSV/SID. Dau vao/expected duoc reuse nguyen tu fixture failed ban dau; chi pipeline adapter version moi khac. Khong thay expected de ep PASS.

Hai query khong scheduler, action, receiver, VM authentication hay index ingest. Khong can bat VM. Chi mo Splunk, khong re-enable bounds scheduler probe da cleanup. Khong thay core app trong container truoc khi regression duoc review.

## Tai lap offline va historical guards

```powershell
wsl --exec python3 -B /mnt/d/project1/cybersecurity-ai-soc-lab/tools/prepare_week5_key_regression.py --check
wsl --exec python3 -B /mnt/d/project1/cybersecurity-ai-soc-lab/tools/verify_splunk_app.py
```

9 package tests pass offline, including selection/snapshot preservation, disabled/action guards and explicit string-serializer path guard. Offline khong bien dich SPL. `preparation.json` giu hash source/query moi. App README/manifest version tuong ung candidate; hash cua native pass cu van mo ta source cu. Guard trong prepare_week5_bf_arrival_probe.py se dung neu dung source moi de regenerate fixture lich su: khong go guard hay ghi de hash report cu. Dung bo key-string-repair nay de test candidate moi.

Sau ca hai CSV PASS moi xem xet backup effective live config, dong goi va cai candidate disabled, btool/REST/owner/ACL/index comparison/rollback. Chua nghiem thu SCH/THR/ERR/E2E hay tag frozen chi tu key fix.

String mapping reference: https://help.splunk.com/en/splunk-cloud-platform/spl-search-reference/10.4.2604/evaluation-functions/multivalue-eval-functions

## Native retests reviewed on 2026-11-18: both bounded controls pass

native-adapter-explicit-input-check.csv SHA256 d75fb1130a43a46e581ab86f218568820511f908abfecd449099daf21e246432 has all nine unique K01–K09 controls, all PASS_ADAPTER_STRING_KEY_EXPLICIT_INPUT. Materials/keys/methods/normalization independently match controls.json, not merely exported flags. All eight valid materials contain strings only and independently recomputed UTF-8 SHA256 equals contract key. Seven non-BF raw input hashes independently match canonical raw strings; BF K01/K08 raw checks are not applicable. K07 correctly remains missing/N/A even though its raw hash is present.

K06/K09 now have expected source/sourcetype/raw SHA and valid raw_sha256 keys, including Unicode/quote/backslash content. Their first CSV stays FAIL. The explicit-input variant establishes successful fallback under known input; the first export omitted provenance so it cannot establish exactly which original precondition failed. Do not rewrite historical results or call this a production input fix.

native-bf-phase-retest.csv SHA256 997cf3b42a680c105e9e0216798b7f055b31d5b8235be47139a01d7b4043bd45 has all 35 unique case/phase rows, all PASS_FULL_BF_PHASE_EXPECTATION, mismatch_groups=0. Actual/expected rows 15/15 and exact expected key sets independently match original fixtures, yielding five distinct keys. F02 counts 5,6,6 under one identical contract key; F03 retains two distinct source keys. This closes the native string-key regression for these synthetic inputs, not scheduler/receiver/suppression behavior.

Clean audit: evaluation/week5_reports/key_string_native_retest_review.json. Both CSVs and prepared query bytes archived under logs/week5-key-repair/native-retests-d75fb113-997cf3b4/. Runtime SIDs/query text and warning/profile timezone evidence not supplied; prepared query hashes are not full runtime attestation. No rerun needed for these successful controls. Original numeric-key failure and original two raw-fallback failures remain preserved.

Next is a fresh live-config backup and disabled 0.1.2 installation/effective config comparison, with reviewable rollback. Repository candidate has native control evidence; lab app was not installed/changed by this review. Do not use the old actions-only patch helper, erase the ledger, enable core or advance formal APP/SCH/THR/ERR/E2E/BEN/FREEZE solely from these controls. Overlap/count-update policy remains a separate decision.
