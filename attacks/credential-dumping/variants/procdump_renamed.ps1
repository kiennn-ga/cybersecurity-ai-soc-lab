<#
.SYNOPSIS
    Biến thể 3 (T1003.001 - Masquerading/Renamed Binary): Giả lập gọi công cụ dump đã đổi tên và thay đổi thứ tự tham số.
.DESCRIPTION
    Biến thể kiểm tra xem tầng phát hiện (SPL) và tầng phân tích (Rule-based vs LLM) có nhận diện được hành vi dump lsass khi tên file thực thi bị đổi thành tên hợp lệ (ví dụ: diagtrack_helper.exe) nhưng vẫn truyền cờ `-accepteula -ma lsass.exe` hay không.
#>

$tempExe = "$env:TEMP\diagtrack_helper.exe"
$dumpOut = "$env:TEMP\diag_out.dmp"

Write-Host "[*] [T1003.001 - Variant: Renamed Binary] Tạo binary giả lập tại $tempExe..." -ForegroundColor Cyan

# Copy cmd.exe sang tên binary ngụy trang để sinh đúng Process Creation log (Sysmon ID 1 / Event 4688) với CommandLine đặc trưng
Copy-Item "C:\Windows\System32\cmd.exe" -Destination $tempExe -Force

Write-Host "[*] Thực thi binary đã đổi tên với tham số chuẩn của ProcDump nhắm vào lsass.exe..." -ForegroundColor Yellow
Start-Process -FilePath $tempExe -ArgumentList "/c echo simulated_procdump -accepteula -ma lsass.exe $dumpOut" -NoNewWindow -Wait

Remove-Item -Path $tempExe -Force -ErrorAction SilentlyContinue
Write-Host "[+] Hoàn tất sinh log biến thể Renamed Binary." -ForegroundColor Green
