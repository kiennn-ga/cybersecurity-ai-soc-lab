# So sánh với hệ thống đã có (Related Work)

> Viết sớm (tuần 1-2), cập nhật dần. Mục đích: định vị project — trả lời "khoảng trống nào project này lấp vào" so với các hệ thống/nghiên cứu đã công bố. Không chạy lại hệ thống của họ, chỉ so sánh dựa trên công bố/tài liệu của họ (ghi rõ hạn chế này trong `limitations.md`).

## 1. SIEM/SOC thương mại có AI

| Hệ thống | Quy mô dữ liệu | Loại model | Benchmark công khai? | Chi phí | Ghi chú |
|---|---|---|---|---|---|
| Splunk ITSI + AI Assistant | | | | | |
| Microsoft Sentinel (Copilot for Security) | | | | | |
| Elastic Security AI Assistant | | | | | |
| IBM QRadar Advisor | | | | | |

## 2. Nghiên cứu học thuật

Tìm trên Google Scholar / arXiv: "LLM SOC triage", "LLM alert triage", "LLM incident response", "LLM threat detection evaluation".

| Nguồn (tên, năm) | Phương pháp đánh giá | Tập dữ liệu dùng | Có baseline rule-based không | Tóm tắt (paraphrase, không copy nguyên văn) |
|---|---|---|---|---|
| | | | | |

## 3. Mã nguồn mở / open benchmark

| Dự án | Có pipeline end-to-end không | Ghi chú |
|---|---|---|
| | | |

## Khoảng trống project này lấp vào

> Viết 1 đoạn sau khi điền đủ 3 bảng trên. Ví dụ hướng lập luận: hầu hết công cụ thương mại không công bố số liệu so sánh có AI/không AI; nghiên cứu học thuật thường đánh giá model đơn lẻ, không gắn với pipeline Sysmon/Splunk thật; project này có cả hai (pipeline thật + so sánh AI/baseline có kiểm chứng).

## Hạn chế của so sánh này

- Không chạy lại hệ thống/nghiên cứu được liệt kê, chỉ dựa trên tài liệu công bố.
- Số nguồn tham khảo có giới hạn (5-8 nguồn), không phải khảo sát toàn diện.
- Mảng LLM cho security thay đổi nhanh; thông tin có thể lỗi thời ngay sau khi viết.
