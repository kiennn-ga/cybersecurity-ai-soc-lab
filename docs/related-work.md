# Các hệ thống và nghiên cứu liên quan

Mục đích: đặt project cạnh các sản phẩm và nghiên cứu đã công bố về dùng LLM ở tầng xử lý cảnh báo, để trả lời "project lấp khoảng trống nào". Không chạy lại hệ thống nào; mọi so sánh dựa trên tài liệu công bố. Mọi nguồn được truy cập ngày **08/12/2026**. Phần tóm tắt là diễn đạt lại, không trích nguyên văn, trừ các con số.

## 1. Sản phẩm SIEM/XDR có tác tử LLM

| Sản phẩm | Làm gì với cảnh báo | Số liệu đánh giá công khai | Nguồn |
|---|---|---|---|
| **Microsoft Security Copilot: Security Alert Triage Agent** (trong Microsoft Defender; trước đây là Phishing Triage Agent) | Chạy khi cảnh báo được tạo, kết luận cảnh báo là độc hại hay báo nhầm, và ghi lý do lên incident. Cảnh báo bị kết luận báo nhầm thì được **tự đóng**; cảnh báo thật để lại cho analyst. Phạm vi: email do người dùng báo cáo (GA); cảnh báo cloud mức cao và cảnh báo danh tính như password spray (Preview). Analyst có thể phản hồi để agent học, hiện chỉ với email | Trang tài liệu chỉ có số đo vận hành (thời gian triage, lượng tiêu thụ), không có số đo độ chính xác | [Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/security-alert-triage-agent) |
| **Splunk Enterprise Security: Triage agent** | Tự phân tích các finding mới đến và đề xuất cách xử lý. Agent chỉ cập nhật trường đề xuất của AI, **không ghi đè** kết luận analyst đã nhập. Yêu cầu Splunk Cloud, bản Premier | Không thấy trong tài liệu đã xem | [Splunk Help: thiết lập Triage/Response agent (ES 8.8)](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/agentic-capabilities-in-splunk-enterprise-security/setting-up-the-triage-and-response-agents-in-splunk-enterprise-security), [Splunk blog RSAC 2026](https://www.splunk.com/en_us/blog/security/from-reactive-to-agentic-with-enterprise-security-at-rsac-2026.html) |
| **Elastic Security: Attack Discovery** | Dùng LLM **gộp các cảnh báo liên quan** thành một "cuộc tấn công" có thể xảy ra: máy và tài khoản liên quan, ánh xạ ATT&CK. Dữ liệu được che theo cùng thiết lập ẩn danh của Elastic AI Assistant | Không thấy trong tài liệu đã xem | [Elastic docs: Attack Discovery](https://www.elastic.co/guide/en/security/8.18/attack-discovery.html) |

## 2. Nghiên cứu và benchmark

| Nguồn | Đánh giá gì | Dữ liệu | Baseline không dùng LLM | Kết quả chính (theo tóm tắt) |
|---|---|---|---|---|
| **ExCyTIn-Bench**, Wu và cộng sự, ICML 2026 ([arXiv 2507.14201](https://arxiv.org/abs/2507.14201)) | Tác tử LLM điều tra mối đe dọa: truy vấn log, lần theo chuỗi bằng chứng để trả lời câu hỏi | Tenant Azure có kiểm soát; 57 bảng log Microsoft Sentinel; 7.542 câu hỏi sinh tự động. Code ở [microsoft/SecRL](https://github.com/microsoft/SecRL) | Không | Model tốt nhất đạt reward 0,606: còn xa mức hoàn thành |
| **CyberSOCEval**, Deason và cộng sự, 2025 ([arXiv 2509.20166](https://arxiv.org/abs/2509.20166)) | Hai nhóm việc SOC: phân tích malware và suy luận từ báo cáo threat intelligence. Thuộc CyberSecEval 4, mã nguồn mở | Không nêu trong tóm tắt | Không | Model lớn và mới làm tốt hơn. Model suy luận không được lợi nhiều như ở bài toán code, toán. Model hiện tại còn xa mức bão hòa |
| **SIABENCH**, Jajodia và cộng sự, 2026 ([arXiv 2603.06422](https://arxiv.org/abs/2603.06422)) | LLM phân tích sự cố và triage cảnh báo, gồm phát hiện cảnh báo giả | 25 kịch bản phân tích sâu, 135 kịch bản triage cảnh báo; 11 model | Không nêu trong tóm tắt | Tóm tắt không nêu số liệu |
| **Towards Agentic Investigation of Security Alerts**, Eilertsen, Mavroeidis, Grov, IEEE BigData 2025 ([arXiv 2604.25846](https://arxiv.org/abs/2604.25846)) | Quy trình agentic: LLM dùng các truy vấn định sẵn và công cụ giới hạn để kết luận một cảnh báo là thật hay giả | Log Suricata (SQL và grep) | Không; so với chính LLM đó khi không có quy trình | Có quy trình thì độ chính xác cao hơn rõ (tóm tắt không có số) |
| **Dynamic Reasoning in Next-Gen Detection and Response**, Canale, 2026, bản thảo gửi USENIX Security 2027, **chưa qua bình duyệt** ([arXiv 2611.33470](https://arxiv.org/abs/2611.33470)) | So sánh bộ phân loại tĩnh, hợp nhất tín hiệu theo đồ thị và tác tử LLM triage, với ngân sách analyst cố định | Bộ mô phỏng doanh nghiệp và cloud; SOREL-20M, BODMAS, LANL, DARPA TC | Có bộ phân loại tĩnh và GraphSAGE; không có rule-based | Để LLM tự đóng cảnh báo không giới hạn thì loại được 90% cảnh báo giả, nhưng cũng âm thầm bỏ 31–44% ca tấn công thật. Khi có đối thủ thích nghi, tỷ lệ né tránh tăng mạnh, trừ khi có một lớp chính sách tất định chặn trước |

## 3. Dữ liệu và cấu hình mở đã dùng

- **[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)** (MIT): 3 dataset dùng cho kiểm chứng ngoài lab ở tuần 9. Đây là log có nhãn kịch bản, không phải benchmark triage. Xem [evaluation.md](evaluation.md) mục 4.
- **[SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)** (CC BY 4.0): cấu hình Sysmon nền của lab.

## Khoảng trống project này lấp vào

Chỉ dựa trên các nguồn ở trên:

- **Sản phẩm:** tác tử triage đã có trong cả ba sản phẩm lớn, và Microsoft đã cho tác tử tự đóng cảnh báo bị kết luận là báo nhầm. Nhưng trong tài liệu đã xem, không sản phẩm nào công bố đánh giá độ chính xác có thể kiểm lại.
- **Nghiên cứu:** đo LLM trên log có sẵn (ExCyTIn-Bench, SIABENCH, Suricata) hoặc trên bộ mô phỏng. Chỉ một nguồn so với baseline không dùng LLM, và đó là bộ phân loại học máy, không phải luật phát hiện.
- **Bằng chứng gần nhất với câu hỏi của project** đến từ bản thảo của Canale: LLM lọc cảnh báo giả rất tốt nhưng bỏ sót tấn công. Đây chính là rủi ro mà tiêu chí an toàn của project đo riêng.

Project này đóng góp ở quy mô nhỏ, theo bốn hướng:

1. **Pipeline nối liền:** Sysmon → Splunk → luật → triage, với ngữ cảnh truy vấn trực tiếp từ Splunk, và bằng chứng của LLM được kiểm ngược về dữ liệu gốc.
2. **So sánh trực tiếp LLM với nhánh rule-based** trên cùng alert.
3. **Ba vòng đánh giá có tiêu chí đặt trước:** mỗi vòng có tập holdout mới; tiêu chí an toàn (không đóng nhầm tấn công) được kiểm độc lập với tiêu chí lọc cảnh báo giả; báo cả kết luận "không cải thiện".
4. **Thử gộp cảnh báo theo hoạt động** (nhánh C), cùng ý tưởng với Attack Discovery của Elastic, nhưng có đo trước/sau.

Đổi lại, quy mô của project nhỏ hơn nhiều so với các benchmark trên: một lab, 50–68 alert mỗi vòng, một người gán nhãn ([limitations](limitations.md)).

## Hạn chế của phần so sánh này

- Không chạy lại hệ thống hay nghiên cứu nào; chỉ dựa trên tài liệu và tóm tắt bài báo. Các bài arXiv chỉ được đọc phần tóm tắt.
- Tài liệu sản phẩm của Splunk và Elastic được đọc qua trang tài liệu và kết quả tìm kiếm ở ngày truy cập. Tính năng agentic đang thay đổi nhanh (Preview, Alpha), nên mô tả có thể lỗi thời sớm.
- 8 nguồn, không phải khảo sát toàn diện. Nguồn của Canale là bản thảo một tác giả, chưa bình duyệt.
