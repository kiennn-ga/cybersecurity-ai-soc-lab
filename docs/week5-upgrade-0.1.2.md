# Cap nhat soc_lab 0.1.1 -> 0.1.2: backup va preflight truoc

Trang thai: package/plan da chuan bi offline; **chua chay backup live, chua cai app**. Agent khong co Docker CLI trong moi truong hien tai; nguoi van hanh chay helper tren host Docker. Khong can bat VM cho stage nay. Docker Desktop va splunk_siem can dang chay.

## Candidate da review

- App 0.1.2, adapter 0.1.1-draft, schema/key contract v1 khong doi.
- Native controls da review: 9 adapter controls voi raw input tuong minh, 35 full BF case/phase; historical FAIL va ledger giu nguyen.
- Package: logs/week5-upgrade/candidate-0.1.2/soc_lab-0.1.2.tar.gz.
- SHA256: 5674fca062a2c4d012e43da42c1d264d91a654243d3fd7073c145eb9d812ff95.
- plan.json ben canh khoa 8 file generated, old/new hashes, source native review hash va image da dung. Package khong co local override, README hay template; khong ghi de cac auxiliary file nay.
- Package creation va tar member hashes da kiem offline. 13 guard tests PowerShell 5.1 da qua; khong goi Docker/REST. Package khong tu cai khi duoc tao.

## Buoc bat dau ngay: host PowerShell tai repo

```powershell
.\tools\preflight_week5_app_upgrade.ps1
```

Khong can mat khau Splunk: helper chi dung Docker voi user splunk va btool/filesystem. Khong co REST POST, config write, extraction vao etc, stop/restart hay enablement. Chi tao archive moi trong /tmp container va thu muc backup/evidence moi tren host. Tar backup co the mat vai phut; giu terminal mo.

Helper se:

1. Kiem package/review hash va candidate files van dung ban da review.
2. Kiem container running, image, mount lien quan va execution user.
3. Lay required app hashes truoc backup, tar moi toan bo /opt/splunk/etc, kiem tar doc duoc, copy host va so SHA256 hai ben.
4. Ghi inventory app/symlink/unknown files va user-scoped soc_lab files. Khong xoa hoac ghi de override.
5. Ghi private btool merged savedsearches/indexes/alert_actions, btool check, core effective settings o app va admin context, app version.
6. So required file hashes sau backup/precheck voi truoc do va known installed 0.1.1. Guard btool can du 4 core disabled=1,enableSched=0,action.webhook=0,alert.digest_mode=0,alert.suppress=0, nguon tu default soc_lab. Truong hop khac giu blocker va dung truoc install.

Moi lan chay tao `logs/week5-upgrade/pre-0.1.2-<UTC>-<GUID>/` rieng; khong ghi de backup cu. Day la live tar archive, khong phai atomic VM/container snapshot. Required 8 app files can on dinh truoc/sau; tar warning/error hoac hash drift se chan chuyen buoc. Archive /etc khong bao gom Splunk /var/index data va khong phai snapshot toan bo lab.

## Ket qua can gui

Gui output cuoi va **preflight-summary.json** tu thu muc EVIDENCE vua in. Ket qua mong doi:

```text
PRECHECK_STATUS: PRECHECK_READY_FOR_REVIEW_NOT_INSTALLED
BACKUP_VERIFIED: True
BASELINE_HASH_MATCHES: 8/8
BLOCKERS: 0
```

Neu REQUIRES_REVIEW/FAILED, gui summary va blocker; khong patch, reset ledger hay xoa override de ep PASS. Neu Docker/container chua chay, bat theo quy trinh lab roi co the chay lai preflight: helper chi backup/read, moi lan tao evidence moi. Khong goi helper patch_soc_lab_actions.ps1 cu.

**Khong gui archive /etc hoac toan bo raw btool**: chung co the chua password/token/endpoint noi bo. Helper khong in noi dung merged config; summary chi chua trang thai, core booleans, hash va blocker. Raw info.csv cua probe truoc cung can giu private.

## Sau preflight: cong review truoc install

Preflight-ready khong phai da cai va khong thay REST runtime inspection. Can doc summary/version/hash/override, luu REST app/search owner/ACL/runtime state rieng, sau do chuan bi lenh install chi 8 file voi post-hash + btool check. Truoc bat action phai doi chieu REST sau nap cau hinh, owner/quyen/index, version 0.1.2 va bon search tiep tuc disabled/unscheduled/webhook off. Chon cach nap cau hinh sau khi review; helper nay khong reload/restart.

## Rollback can chot truoc install

Hien chua co runtime thay doi de rollback. Backup moi va hashes before trong summary/plan la baseline cho buoc cai tiep theo. Ke hoach rollback chi app soc_lab: doc cac member `etc/apps/soc_lab/<required-file>` tu fresh archive vao staging rieng, kiem SHA256 dung before, so installed state voi expected after/partial-install inventory, roi moi thay dung file bi update bang user splunk. Sau do btool/effective REST/disabled guards va version 0.1.1 phai duoc xac minh. Khong restore toan bo /etc de rollback rieng app vi co the ghi de config/probe/index cua app khac.

Neu btool/REST/local override khac baseline thi dung de review; khong tu rollback hoac trich archive vao apps khi chua kiem member/hash. Archive duoc giu nguyen, khong tu xoa file tam/evidence hay doi quyen volume. Chua co lenh install/rollback thuc thi trong stage nay.

Offline tai lap package: `wsl --exec python3 -B /mnt/d/project1/cybersecurity-ai-soc-lab/tools/prepare_week5_app_upgrade.py`. Existing immutable candidate khac bytes se bi tu choi, khong ghi de. Guard tests: tests/test_week5_upgrade_preflight.ps1.

## Fresh preflight reviewed 2026-11-18

Run pre-0.1.2-20261118T073041Z-abd7a54d completed with status PRECHECK_READY_FOR_REVIEW_NOT_INSTALLED. Host archive 543902479 bytes independently rehashed as 32480fc29ab86bb64191b4a03dd49c9498949da4451cef216fc8e55f13995860, matching recorded host/container hash. Eight installed disk files match known 0.1.1; btool check/global reads exit0, both app and admin contexts show all four disabled/unscheduled/webhook-off/digest0/suppress0 with default app origins; blockers0. One file (metadata/default.meta) is intentionally unchanged in candidate, so after_hash_matches=1 is not evidence of partial installation. Clean review: evaluation/week5_reports/app_upgrade_preflight_review.json. No install/reload/restart performed.

## Next read-only REST baseline

```powershell
.\tools\snapshot_week5_app_rest.ps1 `
    -PreflightDirectory '.\logs\week5-upgrade\pre-0.1.2-20261118T073041Z-abd7a54d' `
    -Stage Before
```

Helper verifies same container identity, backup hash and eight current disk hashes, then one interactive curl command performs two loopback GETs (app and saved searches) with --fail/--fail-early. Enter admin password at terminal once, not in command line/chat. No POST, install, reload/restart, action or enable command. If auth/transport fails, raw partial responses remain in a fresh rest-before-GUID folder; do not retry automatically. Rerun same snapshot command manually after resolving password/connectivity; each attempt is separate and no app state changes.

Expected app version0.1.1, own app core searches4, guard errors0, status REST_RUNTIME_GUARDS_CAPTURED_REVIEW_PENDING. ACL review requires existing owner nobody/app sharing/read+write admin/dispatchAs owner, plus disabled/unscheduled/no-actions/webhook-off/per-result/suppression-off. Other-app globally shared entries in namespace listings are kept raw but excluded from this app comparison. Unexpected owned soc_lab entries, ACL/runtime flags or version produce review blockers, never an automatic modification.

Send output and rest-summary.json only. app.json/searches.json remain private; helper reports search hashes without printing search bodies. Query text equivalence is deliberately pending independent comparison of preserved raw data against pre-repair source; a matching version alone is not proof of the effective search body. This read-only capture does not install candidate or refresh Splunk config. Stage After is reserved for later post-install capture and expects eight candidate hashes/version0.1.2; it does not itself perform installation.

Offline parser/ACL guards: tests/test_week5_rest_snapshot.ps1, 19 checks passed without Docker or HTTP. Curl multi-output/fail-early reference: https://curl.se/docs/manpage.html

## Reviewed Before baseline and bounded installation

REST Before `rest-before-9cfb4b4087ba4beb9de86bd28c8c8fa6` passed runtime guards, version 0.1.1 and four core objects. Independent comparison reads the eight original app members from the freshly rehashed /etc backup. All four REST query bodies match exactly after reconstructing the observed conf continuation expansion (one space before each newline); quoted SPL/regex whitespace is never collapsed. Review and deterministic eight-file rollback package are under the preflight directory's `reviewed-install/`. This review supersedes the earlier pending query comparison; it does not change the preserved REST snapshot.

Offline reproduction:

```powershell
wsl --exec python3 -B /mnt/d/project1/cybersecurity-ai-soc-lab/tools/review_week5_upgrade_baseline.py --preflight /mnt/d/project1/cybersecurity-ai-soc-lab/logs/week5-upgrade/pre-0.1.2-20261118T073041Z-abd7a54d --snapshot /mnt/d/project1/cybersecurity-ai-soc-lab/logs/week5-upgrade/pre-0.1.2-20261118T073041Z-abd7a54d/rest-before-9cfb4b4087ba4beb9de86bd28c8c8fa6
```

Next, install only the eight packaged files:

```powershell
.\tools\install_week5_app_upgrade.ps1 `
    -PreflightDirectory '.\logs\week5-upgrade\pre-0.1.2-20261118T073041Z-abd7a54d'
```

The installer binds the review/backup/packages/source hashes, checks the same container identity, takes a fresh interactive GET snapshot, and requires unchanged runtime query hashes and disabled guards. It stages the hash-verified package under a unique /tmp directory, checks exact archive inventory, current file hashes, app/user overrides, symlinks and effective btool guards in app and admin contexts. It writes only named generated files as user splunk, verifies bytes and btool afterwards, and keeps a private per-file journal. README, templates, indexes, other apps and receiver ledger are not written. No reload/restart or search/action enable is performed. Expected success: `DISK_VERIFIED_RUNTIME_LOAD_PENDING`. This is a disk-stage result, not APP/SCH acceptance. Runtime may still expose 0.1.1 until a separately reviewed configuration loading step.

An attempt marker prevents accidental repetition. On failure inspect the result/journal; do not delete markers to rerun. The guarded rollback is available after a recorded install attempt:

```powershell
.\tools\install_week5_app_upgrade.ps1 `
    -PreflightDirectory '.\logs\week5-upgrade\pre-0.1.2-20261118T073041Z-abd7a54d' `
    -Mode Rollback
```

Rollback accepts each current target only if it matches its known before or after hash, then restores the eight verified 0.1.1 members. Unknown edits or a truncated file stop for review. It does not restore all /etc, reload, restart, or claim runtime rollback acceptance. Both modes preserve private raw config output and stop without automatic retries or automatic rollback.

Validation: PowerShell parser passed; six offline tests cover strict query comparison, bounded install/rollback and rejection before mutation for unknown edits, overrides and enabled webhook. The actual shell transaction runs against a temporary filesystem with btool mocked. Docker execution remains to be performed in the user's terminal; these checks do not simulate a live Splunk upgrade.

## Runtime upgrade reviewed 2026-11-19

Install `install-450c5698a855481aa04ad43f821db55c` completed its eight-file journal and both effective btool guard contexts. First After snapshot retained runtime 0.1.1 and all four old query bodies; this result is preserved, not accepted as 0.1.2. Private manual webhook probe cleanup `manual-probe-cleanup-c86b9b55f2c04f85b39b992e0e484e9a` subsequently verified disabled/schedule-off/startup-off/actions-empty/webhook-off.

After the requested container restart, snapshot `rest-after-b8820bcd2ff54b0bb26297f1eacef367` reports version 0.1.2 and zero guard errors. Independent package comparison confirms all four runtime query bodies match the exact hashed 0.1.2 sources (only known conf newline expansion allowed). ACL owner nobody, app sharing, read/write admin, dispatchAs owner, schedules/windows, suppression settings and endpoint remain as reviewed Before. All four core searches are disabled, unscheduled, startup-off, actions empty and webhook-off. Clean report: `evaluation/week5_reports/app_upgrade_runtime_review.json`; reproducer: `tools/review_week5_app_runtime.py --preflight <preflight-directory> --snapshot <After-directory>`.

This closes the bounded disabled-app upgrade/runtime comparison. It does not establish scheduler execution identity, live action delivery of repaired keys, full APP-01 operation, SCH/THR/ERR/E2E/BEN or freeze acceptance. Keep installed core disabled. Next work is an isolated synthetic BF scheduling/arrival/replay probe plan using the repaired adapter, with explicit overlap/grace and same-key count-update expectations before activation; do not repeat successful native controls or regenerate historical fixtures with changed source hashes.
