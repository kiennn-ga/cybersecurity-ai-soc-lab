# Giới hạn và hướng phát triển

> Cập nhật liên tục trong suốt project, không chỉ viết ở cuối.

## Giới hạn hạ tầng

- Lab quy mô nhỏ (2 VM), không phản ánh môi trường doanh nghiệp.
- Máy 16 GB RAM: một số VM phải tắt luân phiên theo kịch bản, không chạy đồng thời toàn bộ hạ tầng.
- *(Bổ sung khi phát sinh)*

## Giới hạn phát hiện (detection)

- `nmap/` (T1046): Sysmon không ghi lại gói quét, chỉ ghi `NetworkConnect` khi tiến trình khớp luật — dấu vết đáng tin cậy hơn nằm ở Windows Firewall log, hiện chưa thu thập trong `forwarder/inputs.conf`. Xem `attacks/nmap/README.md`.
- `lateral-movement/` (T1021): chưa triển khai — xem cổng quyết định ở `attacks/lateral-movement/README.md` và `docs/devlog.md`.
- *(Bổ sung khi phát sinh — ví dụ biến thể SPL nào bị bỏ sót ở tuần 8)*

## Giới hạn dịch vụ AI

- *(Điền ở tuần 6-7: độ trễ, chi phí, lỗi thường gặp của LLM)*

## Giới hạn đánh giá (evaluation)

- `ground_truth.csv` do một người gắn nhãn (chính tác giả), có thể thiên vị.
- Luật baseline (`baseline_rules.yaml`) được khóa trước khi xem kết quả AI (tag `baseline-frozen`), nhưng người viết luật biết trước toàn bộ kịch bản tấn công — baseline có lợi thế "biết đề thi" so với một hệ thống triển khai thực tế.
- Cỡ mẫu nhỏ (giới hạn bởi thời gian 10 tuần).
- *(Điền thêm ở tuần 8-9 sau khi có số liệu thật)*

## Giới hạn kiểm chứng ngoài lab (external validation)

- Dữ liệu ngoài (Mordor/EVTX-ATTACK-SAMPLES) không có đủ ngữ cảnh để enrichment (không có Splunk REST thật đứng sau), nên nhánh AI có thể hoạt động kém hơn so với trên log lab — đây là so sánh công bằng, không phải lỗi của hệ thống.
- Format field giữa các bộ dữ liệu có thể khác nhẹ so với add-on đang dùng; cần kiểm tra field mapping trước khi tin số liệu.
- *(Điền kết quả thật ở tuần 8)*

## Hướng phát triển (nếu làm tiếp)

- *(Điền ở tuần 9-10)*
