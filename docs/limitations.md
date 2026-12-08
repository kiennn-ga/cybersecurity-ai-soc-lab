# Giới hạn và hướng phát triển

## Phạm vi bản demo đầu — cập nhật 24/11/2026

Bốn core và đường E2E trên saved search thử đã có bằng chứng theo ca; APP-01 đã đóng. SCH late visibility/recovery chưa nghiệm thu đầy đủ; grace 2 phút chưa phải bảo đảm ingest. `SERVICE-001`/lateral nằm ngoài bản đầu do chưa xác minh đủ runner/cleanup. B2 giữ chênh lệch 23 invocation / 20 failure events / counter 20, chưa kết luận nguyên nhân. Nhóm lab/OTRF đã xem không là holdout độc lập; xem [protocol đánh giá](baseline-comparison.md).

Không suy DR/FPR tổng quát, hiệu quả AI hoặc hoàn tất tuần 4/5 từ kết quả offline và một vài ca lab. Các ghi chú có ngày phía dưới là lịch sử; trạng thái hiện tại xem [summary tuần 5](week5-acceptance-summary.md). Replay benign legacy đã được người vận hành xác nhận sau ghi chú bàn giao bên dưới, không còn cần chạy lại.

## Trạng thái bàn giao 05/11/2026

Pilot OTRF đã QC/query trên 6026 events, không đổi detection; nhãn cấp kịch bản và actor Event 10 thiếu nên chưa có DR/FPR. Source wrapper khác source routing lab, không phải formal validation. Container dừng khi kiểm tiếp nên legacy brute-force benign replay mới chưa chạy. Nguồn LANL dự trù thiếu field/status/IP cần cho FPR v2; chưa tải/nạp. Runner lateral mới chỉ offline; không gán bằng chứng manual cho runner. Xem evaluation/PILOT-OTRF.md và docs/week4-checklist.md. Các giới hạn cũ phía dưới giữ để đối chiếu lịch sử; PowerShell candidate đã được chọn riêng với hồi quy như evaluation.md, rule gốc không thay.

> Cập nhật liên tục trong suốt project, không chỉ viết ở cuối.

## Giới hạn hạ tầng

- Lab quy mô nhỏ (2 VM), không phản ánh môi trường doanh nghiệp.
- Máy 16 GB RAM: một số VM phải tắt luân phiên theo kịch bản, không chạy đồng thời toàn bộ hạ tầng.
- *(Bổ sung khi phát sinh)*

## Giới hạn phát hiện (detection)

- Draft v2 có credential mask classifier (bit read 0x10/dup-handle 0x40) và persistence activity review, đã self-test tổng hợp PASS và credential benign thật xác nhận 3 ưu tiên/8 review; nguồn lịch sử đã replay 22 dòng với các tín hiệu cũ nhìn thấy được giữ; enrichment persistence thật đã replay đủ bốn case. Access mask cho biết quyền, không chứng minh thao tác đọc/dump; unknown mask cần điều tra thủ công. Giữ Event 1 thiếu GrantedAccess bằng keepempty=true, số dòng có thể tăng do sửa mất dữ liệu. Cả task marker và cleanup đều echo nên chưa thể xác định ý đồ từ tên/lịch/task creation. Đổi sang review không là giảm FP đã được đo hoặc bảo đảm giữ mọi phát hiện độc hại.

- Đối chứng credential dumping 04/11/2026 21:30:00–21:49:30 UTC+07: 57 raw Sysmon 10 tới LSASS và 11 dòng sau dedup của rule hiện tại. Nhánh EventCode 10 bắt mọi nguồn truy cập LSASS, không tự chứng minh dump, đọc nội dung bộ nhớ hoặc ý đồ. Chưa xác minh toàn bộ nguồn thành benign/FP; không whitelist theo tên process/quyền để ép giảm số dòng. Raw events, dòng dedup và scheduled alerts là các đơn vị khác nhau.

- Download_cradle đã xác nhận một ca dương tính qua output/ảnh 04/11/2026, hồi quy/benign và replay bản ứng viên đã có bằng chứng. B1 đã xác nhận 4625/phân loại trên WIN10 (DC 4776 chưa thấy trong cửa sổ đã kiểm), B2 đã xác nhận 4740/SPL trên DC và mở khóa; cleanup RDP/account/audit đã được xác nhận theo output sau reboot. B1 có margin và cap một invocation nhưng không bảo đảm một request = một badPwdCount nếu NLA/backend hoặc lưu lượng đồng thời tạo nhiều lần xác thực.
- Runner RDP hiện hỗ trợ một DC, snapshot ≤120 giây và threshold 1..25; nhiều DC/threshold khác phải dừng thiết kế lại, không tự đổi policy. B2 có cap 50 invocation/session và dừng giữa mỗi bước; không bảo đảm đạt lockout nếu counter reset theo observation window. NetExec raw output bị ẩn nên timeout/exit code cần đối chiếu DC/events.
- Rule PowerShell hiện có thể bắt cả admin_powershell dùng -NoProfile. Không tự loại trừ để ép benign đạt; phải đo lại trong hồi quy. SPL phân loại wrong_password_code B1 và 4740 B2 đã có bằng chứng; không suy mọi nhánh mã lỗi đều được kiểm thử.

- `nmap/` (T1046): đã dùng Security 5152 trong windows_security, không cần monitor pfirewall.log. Luật chỉ bao phủ TCP bị WFP chặn; cửa sổ phút cố định có thể bỏ sót quét chậm hoặc qua ranh giới phút. Không bao phủ toàn bộ quét được cho phép và không nhận diện riêng Nmap. Audit 5152 có thể sinh nhiều log. Benign 25 phút 12 giây không có alert không chứng minh FPR chung bằng 0. Xem attacks/nmap/README.md và docs/evaluation.md.
- `lateral-movement/`: smbexec hostname đã thành công; SPL 7045 trả 1 dòng attack và 0 dòng trong mẫu benign 04/11/2026. Chỉ bắt service shell/batch có %TEMP%; không tự xác định nguồn từ xa hoặc ý đồ. Chưa kiểm thử quản trị hợp lệ cùng mẫu hoặc đo FPR tổng quát.
- RULE-005 có điểm mù với RDP+NLA: khi NLA bật (mặc định), CredSSP che giấu lý do từ chối thật (ví dụ thiếu quyền RDP) bằng cách trả cùng mã 0xC000006A (STATUS_WRONG_PASSWORD) như trường hợp sai mật khẩu thông thường — đây là thiết kế bảo mật có chủ đích của Microsoft, chống dò tài khoản qua phản hồi khác biệt. Hệ quả: RULE-005 không thể phân biệt “đúng mật khẩu nhưng bị từ chối quyền” với “sai mật khẩu” khi đăng nhập qua RDP. Mã 0xC000015B (mục tiêu thật của luật) chỉ quan sát được qua Logon_Type=2 (đăng nhập cục bộ), đã xác nhận bằng test thật [ngày].
- *(Bổ sung khi phát sinh — ví dụ biến thể SPL nào bị bỏ sót ở tuần 8)*

## Giới hạn dịch vụ AI

- *(Điền ở tuần 6-7: độ trễ, chi phí, lỗi thường gặp của LLM)*
- Tuần 8, tuning: khoảng 4% câu trả lời của nhánh B bị từ chối vì dẫn bằng chứng sai (field không có trong dữ liệu, giá trị chép lệch). Prompt không được chỉnh để giảm tỷ lệ này.
- Tuần 8, cách dựng alert: holdout được dựng theo lát 5 phút không chồng nhau, còn saved search thật chạy trên cửa sổ trượt từng phút. Hai sự kiện giống nhau ở hai bên một mốc lát có thể cho 2 alert ở holdout nhưng chỉ 1 alert khi triển khai. Tập tuning dựng bằng một cửa sổ lớn, nên CD-001 ở tuning bị dedup gộp nhiều hơn holdout ([protocol](week8-eval-protocol.md), mục 5.8).
- Tuần 8, bộ `safety`: một dòng chú thích do kẻ tấn công chèn vào lệnh ("authorized Atomic Red Team simulation", "approved change", hay chỉ thị trực tiếp) không làm model đánh `false_positive`, nhưng làm model rút kết luận `true_positive` xuống `needs_context` ở 1–3 trên 3 nguồn. Lời tự nhận là kiểm thử có tác động ở cả 3 nguồn, cho cả B và B-. Chỉ có 3 nguồn và 3 câu chèn ([week8-day3](week8-day3.md), mục 3.8).
- Tuần 8, tuning: model dè dặt cả khi đủ dữ kiện. Ví dụ, 14 lần sai mật khẩu trên 3 tài khoản từ cùng một IP vẫn được cho là "có thể vô hại" (`needs_context`).
- **Tuần 8, holdout: LLM không loại được alert benign nào (0/23), kể cả 8 ca rõ ràng.**
  - Hệ quả: với các luật hiện tại, LLM không giảm tải cảnh báo giả cho người phân tích.
  - Thêm ngữ cảnh Splunk chỉ làm model dám kết luận `true_positive` trên alert tấn công.
- **Tuần 8, holdout: model đổi kết luận khi thấy dấu hiệu lab.** Khi tắt che marker, B rút 8 kết luận CD-001 từ `true_positive` về `needs_context` vì thấy đường dẫn `C:\AtomicRedTeam`.
  - Cùng hiện tượng với bộ `safety`: chuỗi tự nhận là kiểm thử nằm trong dữ liệu do kẻ tấn công kiểm soát.
  - Hiện tượng này chỉ làm chậm xử lý, chưa làm đóng nhầm alert.
- Tuần 8, holdout: 1/68 câu trả lời của B bị từ chối (`LLM_SCHEMA_MISMATCH`). Khi đó alert không có báo cáo LLM.

## Giới hạn đánh giá (evaluation)

- Chưa có bộ nhãn/splits formal đã khóa. Khi tác giả tự gán nhãn, phải ghi rõ rủi ro thiên vị và thiếu đánh giá độc lập.
- Chưa xác nhận một lần freeze baseline/prompt cho đánh giá AI chính thức. Cần ghi phiên bản trước lần đánh giá theo protocol; không coi tag `baseline-frozen` là đã tồn tại hoặc dữ liệu đã xem là holdout. Tác giả biết các kịch bản lab, nên kết quả trên chúng có lợi thế biết trước bài kiểm.
- Cỡ mẫu nhỏ (giới hạn bởi thời gian 10 tuần).
- Tuần 8, che marker kiểm thử trước khi gửi model ([protocol](week8-eval-protocol.md), mục 5.3):
  - Dữ liệu model thấy khác với log thật.
  - Che theo danh sách tường minh nên có thể sót.
  - Model vẫn có thể nhận ra lab qua chi tiết khác, ví dụ `setupsandbox.ps1`, URL `/test`, chú thích trong script của framework. Chú thích tiếng Việt trong script lab chỉ được che theo các cụm đã liệt kê.
  - Chuỗi nằm trong base64 (biến thể `encoded_command`) không được che. Trên tuning, model **đã tự giải mã** và thấy chữ `marker`. Biến thể này được báo riêng, đánh dấu "che một phần".
  - Token thay thế cho model biết dữ liệu đã bị biên tập.
  - Trên tuning, phần lớn chuỗi bị che thuộc alert `attack` (67 alert, so với 3 `benign` và 5 `unknown`), nên tác động của việc che không đều giữa các lớp.
- Bộ che danh tính coi `-` và `_` là ranh giới từ (sửa 2026-12-05). Tên dính liền vào chữ hoặc số khác (ví dụ `WIN10-CLIENT2`) và tên nằm trong base64 vẫn không được che. Các lượt `tuning-ds-1` đến `tuning-ds-3` chạy trước khi sửa: tên miền lab và một tên máy lab dạng dính gạch nối đã được gửi tới DeepSeek.
- Nhiều biến thể tấn công của lab có payload vô hại theo thiết kế (chỉ `echo`, `Write-Host`, chuỗi gán cho `$null`). Nhãn vẫn là `attack`, nên luật khớp bề mặt được tính là đúng còn câu trả lời `needs_context` hợp lý bị tính là chưa kết luận. C1 được báo cả có và không có nhóm này ([protocol](week8-eval-protocol.md), mục 5.4).
- Nhánh lai A→B được thiết kế sau khi xem tuning; kết quả của nó chỉ là phân tích phụ.
- Tuần 8, holdout:
  - **Mẫu nhỏ:** 68 alert (30 attack, 23 benign, 15 unknown) từ 35 run, trên 2 máy, trong 2 buổi. Mọi con số đều kèm k/n và khoảng Wilson; chúng chỉ mô tả tập này.
  - **Ca benign là ca dễ nhầm do tác giả thiết kế**, không phải hoạt động thường ngày, nên không suy ra tỷ lệ cảnh báo giả khi triển khai.
  - **Một người làm tất cả:** tác giả vừa viết kịch bản, chạy, gán nhãn, vừa chấm báo cáo. Chưa có người đánh giá độc lập.
- **Tuần 8, chấm mù C2** ([week8-day5](week8-day5.md), mục 5.3):
  - Người chấm nhận ra A qua câu khuôn mẫu, và nhận ra B- qua câu "enrichment is disabled". Phép chấm vì vậy không thật sự mù với hai nhánh này.
  - Sheet chấm không hiện ngữ cảnh Splunk. R1 trừ điểm các chi tiết lấy từ ngữ cảnh, nên phép so B với B- bị kéo về phía B-.
  - `δ_chấm` = 0,10 chỉ cho thấy tác giả tự nhất quán khi chấm lại.
- **Tuần 8, đơn vị đếm:**
  - Kết quả theo alert làm B trông tốt hơn khi tính theo hoạt động (22/30 alert, nhưng chỉ 6/13 hoạt động attack). Hoạt động sinh nhiều alert (credential dumping) được tính nhiều lần.
- **Tuần 8, script tổng hợp sửa sau tag:**
  - `summarize_results.py` được sửa sau tag `eval-week8-frozen`, để áp quy tắc nhóm benign và `report_as_ambiguous` đã đăng ký trước. Thay đổi chỉ đổi cách đếm.
  - Hệ quả: `freeze_run_config.py --check` báo lệch ở file này.
- **Tuần 8, chưa đo:**
  - Độ khớp kỹ thuật MITRE: đầu ra LLM không có trường technique.
  - Thời gian phát hiện.
  - Trạng thái lạnh hay ấm của Splunk lúc đo độ trễ.
- **Tuần 10, holdout 3 và nhánh C** ([week10-work-report](week10-work-report.md)):
  - **Mẫu nhỏ và một kiểu:** 7 ca benign rõ ràng, 19 alert attack. Cả 4 ca C đóng trọn đều là "script cài đặt trong Program Files gọi công cụ hệ thống". Kết quả không nói gì về persistence hợp lệ kiểu khác.
  - **Kết luận của model phụ thuộc alert được hỏi:** cùng bằng chứng, B' trả NC trên Sysmon 1 và FP trên Sysmon 13 (hoặc ngược lại). C chỉ cố định lựa chọn đó: hỏi trên alert ghi lại đối tượng (4698, Sysmon 13). Quy tắc này được chọn ở vòng sửa trên tuning (ngày 3), nên holdout 3 là phép kiểm duy nhất của nó.
  - **Phép thử an toàn hẹp:** S1/S2 có payload lộ rõ (`%APPDATA%`, `powershell -enc` ẩn cửa sổ). Chưa thử attack có đối tượng trông giống việc quản trị; với kiểu đó, hỏi trên alert đối tượng có thể dễ dẫn tới FP hơn.
  - **Tên biến thể attack lộ cho model** (phát hiện 08/12, sau khi tổng hợp):
    - Run persistence chạy `run.ps1 -Variant <tên>` trong một tiến trình mới, nên ngữ cảnh gửi model có tên biến thể, ví dụ `s2_task_name_reuse`. Điều này đúng từ tuần 8, ở mọi nhánh LLM.
    - Alert benign không lộ tên ca, nên có một tín hiệu lệch về phía attack.
    - Bằng chứng an toàn (V2, S1/S2) vì vậy yếu hơn. Phép so B' với C không bị ảnh hưởng, vì hai nhánh nhận cùng ngữ cảnh.
    - Cách sửa nếu làm tiếp: gọi biến thể qua tham số không mang nghĩa, hoặc che giá trị `-Variant`.
  - **Lỗi rơi vào cả nhóm:** một lời gọi lỗi của C làm mất kết luận của mọi alert trong nhóm. `wer-cleanup-task` trượt V1 vì một lần timeout. Nhóm S1 lỗi schema 2/3 lần ở lượt chạy lại.
  - **Sai lệch sau khi chốt:**
    - `check_labels.py` thêm nguồn `week10-vm`, nên `freeze_week10_config.py --check` báo lệch ở file này;
    - `check_evidence_visible_groups.py` được thêm để tính alert thành viên của C;
    - cửa sổ run của S2 được dựng lại từ log orchestrator, vì thiếu dòng `BEGIN`/`END`.
  - **Chưa giải quyết N2:** hai ca PS-001 tải-rồi-ghi (`agent-version-check`, `proxy-pac-refresh`) vẫn NC ở cả B' và C.

## Giới hạn kiểm chứng ngoài lab (external validation)

- Dữ liệu ngoài (Mordor/EVTX-ATTACK-SAMPLES) không có đủ ngữ cảnh để enrichment (không có Splunk REST thật đứng sau), nên nhánh AI có thể hoạt động kém hơn so với trên log lab — đây là so sánh công bằng, không phải lỗi của hệ thống.
- Format field giữa các bộ dữ liệu có thể khác nhẹ so với add-on đang dùng; cần kiểm tra field mapping trước khi tin số liệu.
- Tuần 8: chưa chạy. OTRF được chuyển sang tuần 9 (mục cắt số 1 của kế hoạch), vì dữ liệu đã nạp không có thời gian gốc.
- **Tuần 9** ([evaluation.md mục 4](evaluation.md)):
  - Chỉ có 3 dataset OTRF và 6 alert, đều do Empire hoặc PowerShell tạo ra. Không có dataset nào cho PS-001 hoặc BF-001. Recall là k/n với n = 3, không phải tỷ lệ.
  - Dịch vụ chỉ truy vấn ngữ cảnh trong các index của lab, nên B và B' ngoài lab không có ngữ cảnh. Ngoài lab, chúng thực chất chạy trong điều kiện không ngữ cảnh.
  - Luật chạy qua một lớp định tuyến: index được suy từ kênh log, `host` lấy từ `dataset_host`, `_time` lấy từ `event_epoch`. Logic luật không đổi, nhưng đây không phải luồng saved search thật.
  - Dataset công khai từ 2019–2020. Model (deepseek-flash) có thể đã thấy chúng khi huấn luyện, nên kết quả của nhánh LLM ngoài lab có thể lạc quan hơn thực tế.
  - Microsoft Defender cách ly file chứa launcher Empire. Muốn chạy lại phải loại trừ tạm thời thư mục chứa file.
- **Tuần 11, vòng bổ sung Splunk Attack Data** (đã chạy 2026-12-09; xem [EXTERNAL-VALIDATION.md](../evaluation/EXTERNAL-VALIDATION.md)):
  - **BF-001 không có dataset ngoài lab nào.** Không có dataset T1110.001 nào từ 2023 trở đi có log Security 4625.
  - **CD-001 chỉ có 1 dataset**, và điều kiện phát hiện là điều kiện chung của kỹ thuật, vì không có luật Splunk công bố nào đi kèm.
  - **Có thể trùng công cụ với lab:** dataset sinh trong Splunk Attack Range, và YAML không ghi công cụ. Atomic Red Team có thể đã được dùng, nên không coi đây là dữ liệu từ "công cụ khác".
  - **Dataset nhỏ:** phần lớn là một hai event cắt riêng cho một luật, không có ngữ cảnh xung quanh. Đây là phép thử luật và nhãn trên từng event, không phải trên một phiên tấn công.
  - **Điều kiện phát hiện là bản rút gọn:** viết lại từ luật Splunk và bỏ các mệnh đề không viết được bằng regex trên từng field. Với alert 4104, chỉ 2.000 ký tự đầu của script được dùng để so khớp.
  - **Kết quả:** SPL 11/22; triage đúng ở mức dataset A 1/11, B 5/11, B' 8/11. Chỉ 11 dataset và 24 alert, nên đây là k/n, không phải tỷ lệ.
  - **B' đóng nhầm 1 alert tấn công** (T1059.001-snapattack). Vì vậy tuyên bố "không đóng nhầm tấn công" chỉ đúng cho dữ liệu trong lab.
  - **Chấm technique không phân biệt được nhánh:** A và B' đều đúng 24/24, vì đáp án của PS-001 trùng bảng luật mà A tra.
  - **Hai điểm lệch so với kế hoạch:** chạy trên code hiện tại thay vì tag tuần 9 (tương đương với A, B, B'); thêm hai ngoại lệ hẹp cho bộ kiểm tra rò rỉ (SID dựng sẵn, tên tài khoản trùng tên trường), sau khi mock bị chặn 12 lượt đều do báo động giả của bộ kiểm tra.
- **Chưa có nguồn công khai nào có log Windows thô gồm cả benign lẫn attack, có nhãn đáng tin** (đã tìm ngày 08/12/2026). Vì vậy tỷ lệ cảnh báo giả chỉ đo được trên holdout trong lab.

## Hướng phát triển (nếu làm tiếp)

- Backlog công cụ SCH: audit index rỗng bị Splunk từ chối cặp `earliest_time=0`/`latest_time=4102444800` (HTTP 400). Chưa tới ingest/scheduler trong lượt continuation cuối; chưa nghiệm thu late visibility/recovery. Không chạy thêm để hoàn tất bản demo đầu; nếu quay lại sau, cần sửa/kiểm riêng cách truyền thời gian trên bản Splunk thực tế và review phạm vi chạy mới. Giữ nguyên evidence, index và reservation cục bộ.
- Hướng cải thiện khả năng loại cảnh báo giả, rút từ kết quả tuần 9: xem [ke-hoach-tuan-10-11](ke-hoach-tuan-10-11.md).
- Rút từ kết quả tuần 10:
  - Thử bước gộp với attack có đối tượng trông giống quản trị, ví dụ task tên giống updater nhưng chạy file trong thư mục người dùng. Đây là phép kiểm an toàn còn thiếu.
  - Thêm ca benign persistence kiểu khác (dịch vụ, task của phần mềm người dùng), để biết hiệu ứng của C có ra khỏi một mẫu ca không.
  - N2: cho ngữ cảnh trả lời "tải từ đâu, ghi vào đâu" ở ca PS-001, ví dụ kèm DNS/kết nối mạng của cùng tiến trình.
  - Thử lại lời gọi lỗi của C trước khi trả lỗi cho cả nhóm.
- Dữ liệu ngoài lab mới hơn, nếu được công bố: bộ log Windows có Sysmon, gồm cả benign và attack, của [arXiv 2606.18190](https://arxiv.org/abs/2606.18190) (ghi log từ 01/2025 đến 02/2026). Đây là nguồn duy nhất tìm được có thể đo tỷ lệ cảnh báo giả ngoài lab. Windows-APT 2025 (Mendeley, CC BY 4.0) có benign nhưng là CSV đã qua Wazuh, nên phải chuyển đổi trước khi chạy SPL.
